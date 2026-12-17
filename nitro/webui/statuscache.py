"""Single background host snapshot; requests never wait for host commands."""
import copy
import threading
import time
from pathlib import Path

_LOCK = threading.Lock()
_CACHE = {}
_RUNNING = set()
_GENERATION = {}
TTL = 30


def invalidate(path):
    key = str(Path(path).resolve())
    with _LOCK:
        _GENERATION[key] = _GENERATION.get(key, 0) + 1
        if key in _CACHE:
            _CACHE[key]['expires'] = 0


def read(path, collect):
    key = str(Path(path).resolve())
    now = time.monotonic()
    with _LOCK:
        entry = _CACHE.get(key, {})
        if now >= entry.get('expires', 0) and key not in _RUNNING:
            _RUNNING.add(key)
            generation = _GENERATION.get(key, 0)
            def refresh():
                try:
                    data = collect(Path(key))
                    with _LOCK:
                        if generation == _GENERATION.get(key, 0):
                            _CACHE[key] = {'data': data, 'at': time.time(), 'expires': time.monotonic()+TTL}
                except Exception as exc:
                    with _LOCK:
                        prior = _CACHE.setdefault(key, {})
                        prior.update(error=str(exc)[:200], expires=time.monotonic()+5)
                finally:
                    with _LOCK:
                        _RUNNING.discard(key)
            threading.Thread(target=refresh, daemon=True, name='nitro-control-status').start()
        result = copy.deepcopy(entry.get('data', {}))
        result.update(pending=not bool(entry.get('data')), refreshing=key in _RUNNING,
                      collected_at=entry.get('at'), stale=now >= entry.get('expires',0),
                      collection_error=entry.get('error', ''))
        return result
