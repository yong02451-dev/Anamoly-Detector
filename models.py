from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from pathlib import Path
from datetime import datetime, timezone, timedelta

FILETIME_EPOCH_AS_UNIX_SECONDS = -11644473600  # seconds between 1601 and 1970
TICKS_PER_SECOND = 10_000_000  # FILETIME ticks = 100ns intervals
@dataclass
class WitnessEvent:
    full_path: Optional[str]
    filename: str
    sha1: Optional[str]
    artifact_type: str
    event_type: str
    timestamp: datetime
    host: str
    metadata: dict = field(default_factory=dict)
    
    def __post_init__(self):
        if not self.filename and self.full_path:
            self.filename = Path(self.full_path).name
            #self.filename = self.filename.name.lower()
        self.filename = self.filename.lower()
        #print(self.filename)
        
    def get_match_keys(self) -> list[str]:
        keys = []
        if self.full_path:
            keys.append(f"host:{self.host}|path:{self.full_path}")
        if self.filename:
            keys.append(f"host:{self.host}|name:{self.filename}")
        if self.sha1:
            keys.append(f"host:{self.host}|hash:{self.sha1}")
        return keys
            


    # Windows FILETIME epoch (1601-01-01) in terms of the Unix epoch (1970-01-01),
    # expressed in 100-nanosecond intervals ("ticks").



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


if __name__ == "__main__":
    # unix_epoch test
    print("unix_epoch:", to_utc(1751500000, "unix_epoch"))

    # datetime_utc test
    print("datetime_utc:", to_utc(datetime(2026, 7, 9, 12, 0, 0), "datetime_utc"))

    # win_filetime test — this is a real known FILETIME value, corresponds
    # to 2024-01-01 00:00:00 UTC roughly, verify the printed output makes sense
    print("win_filetime:", to_utc(133481280000000000, "win_filetime"))

    