import { getRouteApi } from "@tanstack/react-router";
import { PageHeader } from "@/components/common/page-header";
import { TrashList } from "@/features/data-management/components/trash-list";

const route = getRouteApi("/trash");

export function TrashRoute() {
  const { page } = route.useSearch();
  const navigate = route.useNavigate();
  return (
    <>
      <PageHeader
        title="Thùng rác"
        description="Dự án, bản mã nguồn và lượt quét ở đây bị ẩn khỏi mọi danh sách và số liệu nhưng chưa bị xóa: khôi phục để dùng lại. Xóa vĩnh viễn chỉ thực hiện từ đây, sau khi xem phạm vi ảnh hưởng và gõ đúng tên để xác nhận. Dữ liệu nghiên cứu được bảo vệ không bao giờ vào Thùng rác."
      />
      <TrashList
        page={page}
        onPageChange={(next) => void navigate({ search: { page: next } })}
      />
    </>
  );
}
