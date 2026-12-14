/**
 * Simple sliding-window in-memory rate limiter middleware for verification routes.
 */
function createRateLimiter(options = {}) {
  const windowMs = options.windowMs || 60 * 1000;
  const maxRequests = options.maxRequests || 30;
  const buckets = new Map();

  return function rateLimiter(req, res, next) {
    const key = req.ip || (req.connection && req.connection.remoteAddress) || 'local';
    const now = Date.now();
    const timestamps = (buckets.get(key) || []).filter((ts) => now - ts < windowMs);

    if (timestamps.length >= maxRequests) {
      return res.status(429).json({
        error: 'Too many verification requests in a short time. Please wait a minute and try again.',
        retryAfterSeconds: Math.ceil(windowMs / 1000)
      });
    }

    timestamps.push(now);
    buckets.set(key, timestamps);
    return next();
  };
}

module.exports = { createRateLimiter };
