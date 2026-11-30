-- Pandoc filter for the thesis export:
-- * page break before every level-1 heading (each chapter and front-matter part starts a new page);
-- * the paragraph "[Tạo tự động khi xuất Word]" becomes a Word table-of-contents field (update fields on opening);
-- * HTML comments (source notes) are dropped.

local pagebreak = pandoc.RawBlock("openxml", '<w:p><w:r><w:br w:type="page"/></w:r></w:p>')
local toc = pandoc.RawBlock("openxml",
  '<w:p><w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>' ..
  '<w:r><w:instrText xml:space="preserve"> TOC \\o "1-3" \\h \\z \\u </w:instrText></w:r>' ..
  '<w:r><w:fldChar w:fldCharType="separate"/></w:r>' ..
  '<w:r><w:t>Nhấn chuột phải và chọn Update Field để cập nhật mục lục.</w:t></w:r>' ..
  '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')

local first = true

function Header(el)
  if el.level == 1 then
    if first then
      first = false
      return el
    end
    return {pagebreak, el}
  end
  return el
end

function Para(el)
  -- Match on the ASCII ends of the placeholder so Unicode normalisation of the Vietnamese words does not matter.
  local text = pandoc.utils.stringify(el)
  if text:sub(1, 2) == "[T" and text:sub(-6) == " Word]" and #text < 60 then
    return toc
  end
  return el
end

function RawBlock(el)
  if el.format == "html" and el.text:match("^%s*<!%-%-") then
    return {}
  end
  return el
end

function RawInline(el)
  if el.format == "html" and el.text:match("^<!%-%-") then
    return {}
  end
  return el
end
