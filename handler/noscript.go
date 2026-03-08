package handler

import (
	"fmt"
	"html"
	"math"
	"strings"

	"github.com/xmengnet/dufs/utils"
)

// GenerateNoscriptHTML 为不支持 JS 的浏览器或终端工具生成基础的目录列表 HTML。
// 对应 Rust 版本的 generate_noscript_html。
func GenerateNoscriptHTML(data *IndexData) string {
	var sb strings.Builder

	title := fmt.Sprintf("Index of %s", html.EscapeString(data.Href))

	sb.WriteString("<html>\n")
	sb.WriteString("<head>\n")
	sb.WriteString(fmt.Sprintf("<title>%s</title>\n", title))
	sb.WriteString(`<style>
  td {
    padding: 0.2rem;
    text-align: left;
  }
  td:nth-child(3) {
    text-align: right;
  }
</style>
`)
	sb.WriteString("</head>\n")
	sb.WriteString("<body>\n")
	sb.WriteString(fmt.Sprintf("<h1>%s</h1>\n", title))
	sb.WriteString("<table>\n")
	sb.WriteString("  <tbody>\n")

	// Parent directory
	sb.WriteString(renderParent())

	for _, path := range data.Paths {
		sb.WriteString(renderPathItem(&path))
	}

	sb.WriteString("  </tbody>\n")
	sb.WriteString("</table>\n")
	sb.WriteString("</body>\n</html>\n")

	return sb.String()
}

func renderParent() string {
	value := "../"
	return fmt.Sprintf("<tr><td><a href=\"%s?noscript\">%s</a></td><td></td><td></td></tr>\n", value, value)
}

func renderPathItem(path *PathItem) string {
	href := utils.EncodeURI(path.Name)
	name := html.EscapeString(path.Name)
	
	isDir := path.PathType == "Dir" || path.PathType == "SymlinkDir"
	if isDir {
		href += "/?noscript"
		name += "/"
	}

	mtime := path.Mtime.UTC().Format("2006-01-02T15:04:05.000Z")
	size := formatSize(path.Size, isDir)

	return fmt.Sprintf("<tr><td><a href=\"%s\">%s</a></td><td>%s</td><td>%s</td></tr>\n", href, name, mtime, size)
}

func formatSize(size uint64, isDir bool) string {
	if isDir {
		unit := "items"
		if size == 1 {
			unit = "item"
		}
		if size >= maxSubpathsCount {
			return fmt.Sprintf(">%d %s", maxSubpathsCount-1, unit)
		}
		return fmt.Sprintf("%d %s", size, unit)
	}

	if size == 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := math.Floor(math.Log2(float64(size)) / 10.0)
	idx := int(i)
	if idx >= len(units) {
		val := float64(size) / math.Pow(1024.0, 5)
		return fmt.Sprintf("%.2f PB", val)
	}
	
	val := float64(size) / math.Pow(1024.0, float64(idx))
	return fmt.Sprintf("%.2f %s", val, units[idx])
}
