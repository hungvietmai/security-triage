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


class ScanWithoutPolicy(NotFoundError):
    """A scan whose profile names no safety policy: it never stored a policy summary or dossiers.

    Kept apart from `UnitNotFound`, so a client can tell "this scan has no policy" from "no such
    unit".
    """

    detail = (
        "This scan's profile names no safety policy; no policy summary or evidence dossier "
        "was stored for it"
    )


class DossierNotFound(NotFoundError):
    """A unit of a policy scan whose stored assessment holds no evidence dossier."""

    detail = "No evidence dossier was stored for this unit"


class SnapshotNotFound(NotFoundError):
    detail = "Source snapshot not found in this project"


class ScanProfileNotFound(NotFoundError):
    """A profile filter naming no registered profile and no profile of a stored scan.

    Statistics answer it with 404 rather than zeros, so a mistyped profile never reads as a
    configuration without findings.
    """

    detail = "Scan profile not found"


class SnapshotNotReady(ConflictError):
    detail = "The source snapshot is not ready to be scanned"


class UploadRejected(AppError):
    """An uploaded archive that cannot become a snapshot; the detail says why."""

    status_code = 422
    detail = "The uploaded archive was rejected"


class UploadTooLarge(AppError):
    status_code = 413
    detail = "The uploaded archive exceeds the size limit"


class StorageUnavailable(AppError):
    status_code = 503
    detail = "The object store (SeaweedFS) is unavailable; the upload was not stored"


class ReviewNotAllowed(ConflictError):
    detail = "Only a unit of a completed or partial scan can be reviewed"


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
