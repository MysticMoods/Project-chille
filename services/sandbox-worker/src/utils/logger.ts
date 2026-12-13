type LogLevel = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR' | 'DETONATE';

const LEVEL_WEIGHTS: Record<LogLevel, number> = {
  DEBUG: 10,
  INFO: 20,
  DETONATE: 25,
  WARN: 30,
  ERROR: 40,
};

const CURRENT_LEVEL: LogLevel = (process.env.LOG_LEVEL as LogLevel) || 'INFO';

export const logger = {
  debug(message: string, meta?: unknown) {
    if (LEVEL_WEIGHTS['DEBUG'] >= LEVEL_WEIGHTS[CURRENT_LEVEL]) {
      console.log(`[${new Date().toISOString()}] [DEBUG] ${message}`, meta !== undefined ? meta : '');
    }
  },

  info(message: string, meta?: unknown) {
    if (LEVEL_WEIGHTS['INFO'] >= LEVEL_WEIGHTS[CURRENT_LEVEL]) {
      console.log(`[${new Date().toISOString()}] [INFO] ${message}`, meta !== undefined ? meta : '');
    }
  },

  detonate(jobId: string, message: string, meta?: unknown) {
    if (LEVEL_WEIGHTS['DETONATE'] >= LEVEL_WEIGHTS[CURRENT_LEVEL]) {
      console.log(`[${new Date().toISOString()}] [DETONATE:${jobId.slice(0, 8)}] ${message}`, meta !== undefined ? meta : '');
    }
  },

  warn(message: string, meta?: unknown) {
    if (LEVEL_WEIGHTS['WARN'] >= LEVEL_WEIGHTS[CURRENT_LEVEL]) {
      console.warn(`[${new Date().toISOString()}] [WARN] ${message}`, meta !== undefined ? meta : '');
    }
  },

  error(message: string, error?: unknown) {
    if (LEVEL_WEIGHTS['ERROR'] >= LEVEL_WEIGHTS[CURRENT_LEVEL]) {
      console.error(`[${new Date().toISOString()}] [ERROR] ${message}`, error !== undefined ? error : '');
    }
  },
};
