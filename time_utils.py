from datetime import datetime, timezone, timedelta



FILETIME_EPOCH_AS_UNIX_SECONDS = -11644473600  # seconds between 1601 and 1970
TICKS_PER_SECOND = 10_000_000  # FILETIME ticks = 100ns intervals

def to_utc(raw_value, source_format: str) -> datetime:
        
        """
        Convert a raw timestamp value from a given source format into a
        normalized, timezone-aware UTC datetime.
        """
        if source_format == "win_filetime":
            return _filetime_to_utc(raw_value)

        elif source_format == "unix_epoch":
            # raw_value is seconds since 1970-01-01 UTC
            return datetime.fromtimestamp(raw_value, tz=timezone.utc)

        elif source_format == "datetime_utc":
            # Already a datetime, already UTC — just ensure it's tz-aware
            if raw_value.tzinfo is None:
                return raw_value.replace(tzinfo=timezone.utc)
            return raw_value

        elif source_format == "datetime_local":
            # Naive local datetime — attach a real timezone before converting.
            # Left unimplemented on purpose: we don't yet know what timezone
            # the source host uses, and guessing here would silently corrupt data.
            raise NotImplementedError("datetime_local conversion not implemented yet")

        else:
            raise ValueError(f"Unknown source_format: {source_format}")


def _filetime_to_utc(filetime_value: int) -> datetime:
        
        """
        Convert a Windows FILETIME value (100-ns intervals since 1601-01-01)
        into a UTC datetime.
        """
        if filetime_value < 0:
            raise ValueError(f"Invalid FILETIME value: {filetime_value}")

        seconds_since_filetime_epoch = filetime_value / TICKS_PER_SECOND
        unix_seconds = seconds_since_filetime_epoch + FILETIME_EPOCH_AS_UNIX_SECONDS
        return datetime.fromtimestamp(unix_seconds, tz=timezone.utc)




    