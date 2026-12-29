package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/html"
)

// isBingCNSearchBackend 判断 web_search 后端是否为自研的 Bing 国内版抓取。
// norma 库自带的后端（ddgs=DDG / brave-free / tavily / deepseek）在国内容器里
// 只有 tavily/deepseek 可达；cn.bing.com 国内直连必然可达且免 key，作为国内
// 部署的默认搜索后端（设置页 web_search_backend = "bing-cn"）。
func isBingCNSearchBackend(backend string) bool {
	return strings.EqualFold(strings.TrimSpace(backend), "bing-cn")
}

// BingCNSearchResult 与 norma/tool.SearchResult 同构的输出字段。
type BingCNSearchResult struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Description string `json:"description"`
	Position    int    `json:"position"`
}

// bingCNSearchTool 自研 web_search 的 bing-cn 实现。工具名/入参/出参与 norma 库
// 版本保持同构（name=web_search, in={query,limit}, out={backend,query,results}），
// 技能提示词与既有调用方无需变更。启用 bing-cn 时各 agent 的 EnableWebSearch
// 置 false（库不认识该 backend 会报错），改由工具列表注入本实现。
func bingCNSearchTool() actool.CoreTool {
	return writeTool("web_search",
		"联网搜索（Bing 国内版，免 Key 直连）：查公开情报/CVE/文档资料。输入 query 与 limit，"+
			"返回 {backend,query,results:[{title,url,description,position}]}。",
		obj(map[string]any{
			"query": str("搜索关键词（必填）"),
			"limit": map[string]any{"type": "integer", "description": "返回条数（默认 5，最大 20）"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			q := strings.TrimSpace(a.Query)
			if q == "" {
				return actool.Errorf("Error: query must not be empty"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 5
			}
			if limit > 20 {
				limit = 20
			}
			results, err := BingCNSearch(ctx, q, limit)
			if err != nil {
				return actool.Errorf("Error searching web via bing-cn: " + err.Error()), nil
			}
			out, _ := json.MarshalIndent(map[string]any{
				"backend": "bing-cn",
				"query":   q,
				"results": results,
			}, "", "  ")
			return actool.Text(string(out)), nil
		})
}

// BingCNSearch 抓取 cn.bing.com 搜索结果（HTML 解析，无 key）。导出以供 server
// 的「测试搜索」接口复用同一实现。
func BingCNSearch(ctx context.Context, query string, limit int) ([]BingCNSearchResult, error) {
	if limit <= 0 {
		limit = 5
	}
	u := "https://cn.bing.com/search?q=" + url.QueryEscape(query) + "&setlang=zh-Hans"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.6")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	results, err := parseBingCNResults(string(body), limit)
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, fmt.Errorf("解析到 0 条结果（可能被反爬/改版）")
	}
	return results, nil
}

// parseBingCNResults 从 Bing 搜索结果页提取 <li class="b_algo"> 块。
func parseBingCNResults(page string, limit int) ([]BingCNSearchResult, error) {
	doc, err := html.Parse(strings.NewReader(page))
	if err != nil {
		return nil, err
	}
	var out []BingCNSearchResult
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if len(out) >= limit {
			return
		}
		if n.Type == html.ElementNode && n.Data == "li" && hasClass(n, "b_algo") {
			if r, ok := extractBingResult(n); ok {
				r.Position = len(out) + 1
				out = append(out, r)
			}
		}
		for c := n.FirstChild; c != nil && len(out) < limit; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out, nil
}

func hasClass(n *html.Node, cls string) bool {
	for _, a := range n.Attr {
		if a.Key == "class" {
			for _, f := range strings.Fields(a.Val) {
				if f == cls {
					return true
				}
			}
		}
	}
	return false
}

func findFirstNode(n *html.Node, pred func(*html.Node) bool) *html.Node {
	if pred(n) {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if f := findFirstNode(c, pred); f != nil {
			return f
		}
	}
	return nil
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func extractBingResult(li *html.Node) (BingCNSearchResult, bool) {
	var r BingCNSearchResult
	h2 := findFirstNode(li, func(n *html.Node) bool {
		return n.Type == html.ElementNode && n.Data == "h2"
	})
	if h2 == nil {
		return r, false
	}
	a := findFirstNode(h2, func(n *html.Node) bool {
		return n.Type == html.ElementNode && n.Data == "a"
	})
	if a == nil {
		return r, false
	}
	href := ""
	for _, at := range a.Attr {
		if at.Key == "href" {
			href = at.Val
		}
	}
	r.URL = decodeBingURL(href)
	r.Title = strings.TrimSpace(nodeText(a))
	if p := findFirstNode(li, func(n *html.Node) bool {
		return n.Type == html.ElementNode && n.Data == "p"
	}); p != nil {
		r.Description = strings.TrimSpace(nodeText(p))
	}
	if r.Title == "" || r.URL == "" {
		return r, false
	}
	return r, true
}

// decodeBingURL 处理 Bing 跳转链接（/ck/a?u=a1<base64url>），直链原样返回。
func decodeBingURL(href string) string {
	if !strings.Contains(href, "/ck/a") {
		return href
	}
	u, err := url.Parse(href)
	if err != nil {
		return href
	}
	enc := u.Query().Get("u")
	if enc == "" {
		return href
	}
	enc = strings.TrimPrefix(enc, "a1")
	dec, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return href
	}
	return string(dec)
}
