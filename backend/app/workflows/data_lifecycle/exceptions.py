from app.core.exceptions import ConflictError, NotFoundError


class ItemNotFound(NotFoundError):
    detail = "Không tìm thấy mục này"


class ActionRefused(ConflictError):
    """An archive, trash, restore or permanent deletion the record's state does not allow."""

    detail = "Không thực hiện được thao tác này với mục đã chọn"


class RecordGone(NotFoundError):
    """The record a request writes into was deleted permanently while the request ran."""

    detail = "Mục này không còn tồn tại: nó đã bị xóa vĩnh viễn"


class RecordClosed(ConflictError):
    """New data for a record that is archived or in the trash."""

    detail = "Mục này đang được lưu trữ hoặc ở Thùng rác"


class ProtectionLocked(ConflictError):
    detail = (
        "Bảo vệ «nghiên cứu» do migration đặt cho dữ liệu thực nghiệm của đề án; "
        "không thể đổi hay bỏ qua API"
    )


class PurgeScopeChanged(ConflictError):
    """A permanent deletion of a selection whose confirmation names another set of records."""

    detail = "Phạm vi xóa đã thay đổi; xem lại bản xem trước"


class ProtectionRemovalNotConfirmed(ConflictError):
    """A user protection is removed only with an explicit confirmation."""

    detail = "Bỏ bảo vệ cần xác nhận"
