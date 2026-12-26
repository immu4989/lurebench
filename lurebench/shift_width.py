"""Integer hypergeometric inversion for every outcome of one fixed draw.

Internal callers validate 0 <= sample <= population <= 1000, the reserve
and the one-sided confidence. Compute all endpoints in one population sweep.
"""

from math import comb

from .finite_audit import _SCALE


def _limits(population: int, sample: int, tail_bps: int) -> list[int]:
    """Largest retained event total for each possible sampled event count."""
    if not sample:
        return [population]
    if sample == population:
        return list(range(sample + 1))

    # Among C(N,s) samples, x is the first count with lower-tail mass
    # strictly above cutoff; mass counts samples containing exactly x events.
    # At K=0 every sample contains zero. Turning one non-event into an
    # event increases a sample count by at most one, so x can only stay or
    # rise by one. Finalize U(x) exactly when the current x ceases to qualify.
    x = 0
    tail = mass = comb(population, sample)
    cutoff = tail * (_SCALE - tail_bps) // _SCALE
    limits = []
    for k in range(population):
        other = population - k
        # Only samples with exactly x events that contain the pivot leave
        # this tail. Among non-events, the pivot is exchangeable.
        moved = mass * (sample - x) // other
        tail -= moved
        if tail <= cutoff:
            limits.append(k)
            x += 1
            if x == sample:
                break
            # Of the new samples with x events, x/(k+1) contain the pivot.
            mass = moved * (k + 1) // x
            tail += mass
        else:
            # Of the new samples with x events, (k+1-x)/(k+1) omit it.
            mass = (mass - moved) * (k + 1) // (k + 1 - x)
    limits.append(population)
    return limits


def _worst(population: int, sample: int, reserve: int, tail_bps: int) -> int:
    """Maximum endpoint difference over all reviews up to the reserve."""
    unknown = min(sample, reserve)
    if unknown == sample:
        return population
    if population == sample:
        return unknown
    limits = _limits(population, sample, tail_bps)
    # More unknowns cannot narrow the range: replace cleared decisions
    # first, then confirmed ones. Swapping fraud and benign preserves width.
    return max(limits[f + unknown] + limits[sample - f] - population
               for f in range((sample - unknown) // 2 + 1))
