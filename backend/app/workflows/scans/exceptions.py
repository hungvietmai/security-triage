import urllib.error

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import exc as sa_exc

from app.core.exceptions import AppError, ConflictError, NotFoundError


class ScanNotFound(NotFoundError):
    detail = "Scan not found"


class UnitNotFound(NotFoundError):
    detail = "Location unit not found in this scan"


class ScanWithoutResult(NotFoundError):
    """A scan that ended (or has not ended) without storing a result: nothing to read.

    The detail names the scan's state, so a client never mistakes it for a scan of a
    profile that has no policy.
    """

    detail = "The scan has no stored result"


class ScansNotComparable(ConflictError):
    """Two scans that cannot be compared: not finished, or not of the same snapshot."""

    detail = "These scans cannot be compared"


class ScanNotCancellable(ConflictError):
    detail = "Only a queued or running scan can be cancelled"


class ScanNotRetryable(ConflictError):
    detail = "Only a failed, interrupted or cancelled scan can be started again"


class QueueUnavailable(AppError):
    """The scan could not be handed to the worker queue (the broker is unreachable)."""

    status_code = 503
    detail = "The scan queue (Redis) is unavailable; the scan was not queued"


class ScanClaimLost(Exception):
    """This execution attempt no longer holds the scan: it may not write anything for it.

    Raised when the scan was cancelled, interrupted or claimed by another attempt meanwhile.
    """


INFRA_ERRORS: tuple[type[Exception], ...] = (
    sa_exc.OperationalError,
    sa_exc.InterfaceError,
    sa_exc.TimeoutError,
    BotoCoreError,
    ClientError,
    # Network trouble reaching the registry or codeload; HTTP 4xx is a SourceError instead.
    urllib.error.URLError,
    TimeoutError,
    ConnectionError,
)
