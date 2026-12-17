"""One read-only vulnerability scan per database, with real stage progress."""
import copy
import threading
import time
from pathlib import Path
from .store import Store
from . import scanner

_LOCK = threading.Lock()
_JOBS = {}


def status(path):
    with _LOCK:
        return copy.deepcopy(_JOBS.get(str(Path(path).resolve()), {
            'state': 'idle', 'percent': 0, 'message': 'Ready to check installed software.'}))


def start(path, on_complete=None):
    key = str(Path(path).resolve())
    with _LOCK:
        if _JOBS.get(key, {}).get('state') == 'running':
            return copy.deepcopy(_JOBS[key])
        _JOBS[key] = {'state': 'running', 'percent': 0, 'message': 'Starting the software check.', 'started': time.time()}
    def update(percent, message):
        with _LOCK:
            _JOBS[key].update(percent=max(_JOBS[key]['percent'], min(99, int(percent))), message=message)
    def worker():
        try:
            with Store(Path(key)) as store:
                result = scanner.scan_cves(store, refresh=True, progress=update)
            if on_complete:
                on_complete()
            with _LOCK:
                _JOBS[key].update(state='complete', percent=100, message='Software check complete.',
                                  result=result, finished=time.time())
        except Exception as exc:
            print("[software-check] "+type(exc).__name__, flush=True)
            # No raw provider response, command output or credentials in public status.
            with _LOCK:
                _JOBS[key].update(state='failed', message='The check could not finish. Try again or check the server log.', finished=time.time())
    threading.Thread(target=worker, daemon=True, name='nitro-software-check').start()
    return status(path)
