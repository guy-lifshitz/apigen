from .prng import Stream


def engine_for_seed(seed):
    return "postgres" if Stream(seed, "db:engine").chance(1, 2) else "sqlite"
