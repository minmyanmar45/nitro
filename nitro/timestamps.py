"""Shared source timestamp normalization (syslog timestamps use host timezone)."""
import re
import time
from datetime import datetime
from typing import Tuple

def log_epoch(line: str) -> Tuple[float, bool]:
    """Return source event time; explicitly mark ingestion-time fallback."""
    m = re.search(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:\d{2})?)", line)
    if m:
        try:
            dt = datetime.fromisoformat(m.group(1).replace(",", ".").replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.astimezone()
            return dt.timestamp(), False
        except ValueError:
            pass
    match = re.search(r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:[.,]\d+)? [+-]\d{4}", line)
    if match:
        try:
            value = re.sub(r"[.,]\d+(?= [+-])", "", match[0])
            return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").timestamp(), False
        except ValueError:
            pass
    # Traditional syslog and nginx error logs use the host timezone.
    for pattern, fmt in ((r"\b[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}", "%b %d %H:%M:%S"),
                         (r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}", "%Y/%m/%d %H:%M:%S")):
        m = re.search(pattern, line)
        if m:
            try:
                now = datetime.now()
                if "%Y" not in fmt:
                    dt = datetime.strptime(str(now.year) + " " + m.group(), "%Y " + fmt)
                    if (dt - now).total_seconds() > 86400:
                        dt = dt.replace(year=now.year - 1)
                else:
                    dt = datetime.strptime(m.group(), fmt)
                return dt.astimezone().timestamp(), False
            except ValueError:
                pass
    return time.time(), True

