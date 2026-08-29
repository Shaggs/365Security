from datetime import timezone
from zoneinfo import ZoneInfo

LOCAL_TZ = ZoneInfo("Australia/Adelaide")


def as_local(dt):
    if dt is None:
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(LOCAL_TZ)


def local_datetime(dt, fmt="%d/%m/%Y %H:%M %Z"):
    converted = as_local(dt)
    return converted.strftime(fmt) if converted else ""


def local_date(dt, fmt="%d %B %Y"):
    converted = as_local(dt)
    return converted.strftime(fmt) if converted else ""
