export function mean(xs) {
  if (!xs.length) return 0;
  return xs.reduce((a, b) => a + b, 0) / xs.length;
}

export function stddev(xs) {
  if (xs.length < 2) return 0;
  const m = mean(xs);
  return Math.sqrt(xs.reduce((a, x) => a + (x - m) ** 2, 0) / (xs.length - 1));
}

/** Coefficient of variation: how irregular a series is (0 = perfectly regular). */
export function coefficientOfVariation(xs) {
  const m = mean(xs);
  return m === 0 ? 0 : stddev(xs) / m;
}

export function sigmoid(x) {
  return 1 / (1 + Math.exp(-x));
}

export function clamp(x, lo, hi) {
  return Math.min(hi, Math.max(lo, x));
}
