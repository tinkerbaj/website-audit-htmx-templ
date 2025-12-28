package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"tinker/templates"

	"github.com/a-h/templ"
	"github.com/chromedp/chromedp"
	"github.com/jung-kurt/gofpdf"
)

// --- TYPES ---

type LayoutElement struct {
	URL, Tag, Metrics string
	Image             []byte
}

type SSEMessage struct {
	Event string
	Data  string
}

type SSEData struct {
	Current      int
	Total        int
	ElementCount int
	Message      string
	Type         string // "progress", "page", "done", "error"
}

// --- GLOBALS ---

var (
	clients          = make(map[chan SSEMessage]bool)
	clientsMux       sync.Mutex
	activeAudit      context.CancelFunc
	activeAuditMux   sync.Mutex
	lastGeneratedPDF string
	lastGeneratedMux sync.Mutex
	elementTotal     int
	auditData        SSEData
	auditDataMux     sync.Mutex
)

// --- HELPERS ---

func broadcast(event, html string) {
	clientsMux.Lock()
	defer clientsMux.Unlock()
	msg := SSEMessage{Event: event, Data: html}
	for client := range clients {
		select {
		case client <- msg:
		default:
		}
	}
}

func broadcastUpdate(data SSEData) {
	auditDataMux.Lock()
	auditData = data
	auditDataMux.Unlock()

	percent := 0
	if data.Total > 0 {
		percent = int(float64(data.Current) / float64(data.Total) * 100)
	}

	// Broadcast stats
	var buf bytes.Buffer
	templates.PageStats(data.Current, data.Total, percent).Render(context.Background(), &buf)
	broadcast("page-stats", buf.String())

	buf.Reset()
	templates.ElementStats(data.ElementCount).Render(context.Background(), &buf)
	broadcast("element-stats", buf.String())

	buf.Reset()
	templates.OverallStats(percent).Render(context.Background(), &buf)
	broadcast("overall-stats", buf.String())

	buf.Reset()
	templates.MainProgress(percent).Render(context.Background(), &buf)
	broadcast("main-progress", buf.String())

	// Log entry
	buf.Reset()
	templates.LogEntry(data.Type, data.Message, data.Current).Render(context.Background(), &buf)
	broadcast("log", buf.String())

	if data.Type == "done" {
		buf.Reset()
		templates.CompletionView(data.Message, lastGeneratedPDF).Render(context.Background(), &buf)
		broadcast("done", buf.String())
	}
}

func isExcluded(u string) bool {
	u = strings.ToLower(u)
	excludes := []string{".pdf", ".jpg", ".png", ".css", ".js", "mailto:", "tel:", "whatsapp:"}
	for _, e := range excludes {
		if strings.Contains(u, e) {
			return true
		}
	}
	return false
}

// --- HANDLERS ---

func handleHome(w http.ResponseWriter, r *http.Request) {
	ctx := templ.WithChildren(r.Context(), templates.Index())
	templates.Layout("AuditView | Professional Web Auditing").Render(ctx, w)
}

func eventsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	messageChan := make(chan SSEMessage, 100)
	clientsMux.Lock()
	clients[messageChan] = true
	clientsMux.Unlock()

	defer func() {
		clientsMux.Lock()
		delete(clients, messageChan)
		clientsMux.Unlock()
		close(messageChan)
	}()

	for {
		select {
		case msg := <-messageChan:
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.Event, strings.ReplaceAll(msg.Data, "\n", ""))
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func discoverPages(w http.ResponseWriter, r *http.Request) {
	targetURL := r.FormValue("url")
	filename := r.FormValue("filename")

	if targetURL == "" {
		http.Error(w, "URL is required", http.StatusBadRequest)
		return
	}

	log.Printf("[DISCOVER] Scanning: %s", targetURL)
	ctx, cancel := chromedp.NewContext(context.Background())
	defer cancel()

	ctx, timeoutCancel := context.WithTimeout(ctx, 30*time.Second)
	defer timeoutCancel()

	var links []string
	err := chromedp.Run(ctx,
		chromedp.Navigate(targetURL),
		chromedp.Sleep(2*time.Second),
		chromedp.Evaluate(`Array.from(document.querySelectorAll('a')).map(a => a.href)`, &links),
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	u, _ := url.Parse(targetURL)
	domain := u.Hostname()
	uniqueLinks := make(map[string]bool)
	var filtered []string
	for _, l := range links {
		l = strings.Split(l, "#")[0]
		if strings.Contains(l, domain) && !isExcluded(l) && !uniqueLinks[l] {
			uniqueLinks[l] = true
			filtered = append(filtered, l)
		}
	}

	templates.SelectionView(filtered, filename).Render(r.Context(), w)
}

func stopAudit(w http.ResponseWriter, r *http.Request) {
	activeAuditMux.Lock()
	if activeAudit != nil {
		log.Println("[STOP] Manually signaling cancel to active audit")
		activeAudit()
		activeAudit = nil
	}
	activeAuditMux.Unlock()
	handleHome(w, r)
}

func handleDownload(w http.ResponseWriter, r *http.Request) {
	file := r.URL.Query().Get("file")
	if file == "" {
		lastGeneratedMux.Lock()
		file = lastGeneratedPDF
		lastGeneratedMux.Unlock()
	}

	if file == "" || !strings.HasSuffix(file, ".pdf") || strings.Contains(file, "..") || strings.Contains(file, "/") || strings.Contains(file, "\\") {
		http.Error(w, "Invalid file", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", file))
	w.Header().Set("Content-Type", "application/pdf")
	http.ServeFile(w, r, file)
}

func analyze(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Redirect(w, req, "/", http.StatusSeeOther)
		return
	}

	if err := req.ParseForm(); err != nil {
		http.Error(w, "Failed to parse form", http.StatusBadRequest)
		return
	}

	urls := req.Form["urls"]
	elements := req.Form["elements"]
	properties := req.Form["properties"]
	colorFormat := req.FormValue("colorFormat")
	filename := req.FormValue("filename")

	if len(urls) == 0 {
		http.Error(w, "No URLs selected", http.StatusBadRequest)
		return
	}

	// Default values if none selected
	if len(elements) == 0 {
		elements = []string{"input", "textarea", "select", "img", "svg", "button", "a", "h1", "h2", "h3", "h4", "h5", "h6", "span", "div", "section", "p", "details", "summary", "label", "header", "footer", "nav" , "main", "sidebar", "article", "aside", "body", "caption", "col", "colgroup", "dd", "dfn", "dialog", "dt", "figcaption", "figure", "footer", "form", "hgroup", "head", "header", "hr", "html", "iframe", "img", "input", "ins", "kbd", "keygen", "label", "legend", "li", "link", "main", "map", "mark", "menu", "meta", "meter", "nav", "noscript", "object", "ol", "optgroup", "option", "output", "p", "param", "pre", "progress", "q", "rp", "rt", "ruby", "s", "samp", "script", "section", "select", "small", "source", "span", "strong", "style", "sub", "summary", "sup", "table", "tbody", "td", "textarea", "tfoot", "th", "thead", "time", "title", "tr", "track", "u", "ul", "var", "video", "wbr"}
	}
	if len(properties) == 0 {
		properties = []string{"padding", "margin", "outline", "border", "border-color", "color", "background"}
	}
	if colorFormat == "" {
		colorFormat = "hex"
	}

	// Sanitize filename
	if filename == "" {
		filename = "site_audit.pdf"
	}
	if !strings.HasSuffix(strings.ToLower(filename), ".pdf") {
		filename += ".pdf"
	}
	filename = strings.ReplaceAll(filename, "/", "")
	filename = strings.ReplaceAll(filename, "\\", "")
	filename = strings.ReplaceAll(filename, "..", "")

	auditCtx, auditCancel := context.WithCancel(context.Background())
	activeAuditMux.Lock()
	if activeAudit != nil {
		activeAudit()
	}
	activeAudit = auditCancel
	elementTotal = 0
	activeAuditMux.Unlock()

	go func() {
		defer func() {
			activeAuditMux.Lock()
			activeAudit = nil
			activeAuditMux.Unlock()
			auditCancel()
			log.Println("[AUDIT] Goroutine finished and context cleaned up")
		}()

		u, _ := url.Parse(urls[0])
		targetDomain := u.Hostname()
		results := runTargetedCrawl(auditCtx, urls, targetDomain, elements, properties, colorFormat)

		if len(results) > 0 {
			generateSitePDF(filename, results)
			lastGeneratedMux.Lock()
			lastGeneratedPDF = filename
			lastGeneratedMux.Unlock()
			broadcastUpdate(SSEData{Type: "done", Message: fmt.Sprintf("Success! Saved as %s", filename)})
		} else {
			broadcastUpdate(SSEData{Type: "done", Message: "No elements were captured."})
		}
	}()

	u, _ := url.Parse(urls[0])
	templates.ProgressView(u.Hostname()).Render(req.Context(), w)
}

// --- CORE LOGIC ---

func runTargetedCrawl(pCtx context.Context, urls []string, domain string, elements, properties []string, colorFormat string) []LayoutElement {
	var allResults []LayoutElement
	total := len(urls)

	broadcastUpdate(SSEData{Type: "progress", Message: "Scanner warming up...", Current: 0, Total: total})

	for i, u := range urls {
		select {
		case <-pCtx.Done():
			log.Println("[CRAWL] Stop signal detected in loop")
			return allResults
		default:
		}

		log.Printf("[CRAWL] [%d/%d] Starting fresh session for: %s", i+1, total, u)

		// Create a fresh context for EACH page to avoid session degradation
		ctx, cancel := chromedp.NewContext(pCtx)

		res, err := auditPage(ctx, u, elements, properties, colorFormat)
		if err != nil {
			log.Printf("[ERR] Page %s: %v", u, err)
			broadcastUpdate(SSEData{Type: "error", Message: fmt.Sprintf("Failed %s: %v", u, err)})
		} else {
			allResults = append(allResults, res...)
			log.Printf("[CRAWL] [%d/%d] Success: %s (%d elements)", i+1, total, u, len(res))
		}

		cancel() // Close browser/tab for this page

		broadcastUpdate(SSEData{
			Type:         "page",
			Message:      u,
			Current:      i + 1,
			Total:        total,
			ElementCount: elementTotal,
		})

		time.Sleep(1 * time.Second)
	}

	return allResults
}

func auditPage(ctx context.Context, url string, elements, properties []string, colorFormat string) ([]LayoutElement, error) {
	var results []LayoutElement

	// Timeout per page
	tCtx, tCancel := context.WithTimeout(ctx, 180*time.Second)
	defer tCancel()

	var items []map[string]string

	// STEP 1: Navigate and get element list
	err := chromedp.Run(tCtx,
		chromedp.Navigate(url),
		chromedp.ActionFunc(func(ctx context.Context) error {
			const btn = `#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll`
			sub, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			_ = chromedp.Click(btn, chromedp.ByQuery).Do(sub)
			return nil
		}),
		chromedp.Sleep(3*time.Second),
		chromedp.ActionFunc(func(ctx context.Context) error {
			selector := strings.Join(elements, ", ")
			propJs := "[" + strings.Join(func() []string {
				p := make([]string, len(properties))
				for i, v := range properties {
					p[i] = fmt.Sprintf("'%s'", v)
				}
				return p
			}(), ", ") + "]"

			script := fmt.Sprintf(`(function() {
				const selectors = '%s';
				const props = %s;
				const colorFmt = '%s';

				const rgbToHex = (rgb) => {
					const match = rgb.match(/^rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*(\d+(?:\.\d+)?))?\)$/);
					if (!match) return rgb;
					const r = parseInt(match[1]);
					const g = parseInt(match[2]);
					const b = parseInt(match[3]);
					const a = match[4] ? parseFloat(match[4]) : 1;
					
					const toHex = (n) => n.toString(16).padStart(2, '0');
					let hex = "#" + toHex(r) + toHex(g) + toHex(b);
					if (a < 1) hex += toHex(Math.round(a * 255));
					return hex.toUpperCase();
				};

				const formatColor = (val) => {
					if (!val.startsWith('rgb')) return val;
					const hex = rgbToHex(val);
					if (colorFmt === 'hex') return hex;
					if (colorFmt === 'rgb') return val;
					if (colorFmt === 'both') return hex + " (" + val + ")";
					return hex;
				};

				const all = Array.from(document.querySelectorAll(selectors));
				return all.filter(el => {
					const r = el.getBoundingClientRect();
					const s = window.getComputedStyle(el);
					if (el.closest('#CybotCookiebotDialog')) return false;
					if (r.width < 10 || r.height < 10 || s.display === 'none' || s.visibility === 'hidden') return false;
					if (['DIV', 'SECTION'].includes(el.tagName) && s.backgroundColor === 'rgba(0, 0, 0, 0)' && s.borderWidth === '0px') return false;
					return true;
				}).map(el => {
					if (!el.id) el.id = "audit-" + Math.random().toString(36).substr(2, 5);
					const s = window.getComputedStyle(el);
					const r = el.getBoundingClientRect();
					const tag = el.tagName.toLowerCase();
					
					let metricLines = ["Tag: <" + tag + ">", "Size: " + Math.round(r.width) + "x" + Math.round(r.height) + "px"];
					
					// Add selected properties
					props.forEach(p => {
						let val = s.getPropertyValue(p);
						if (p === 'font-family') val = val.split(',')[0].replace(/['"]+/g, '');
						if (p.includes('color') || p === 'background' || p === 'background-color') {
							val = formatColor(val);
						}
						metricLines.push(p.charAt(0).toUpperCase() + p.slice(1) + ": " + val);
					});

					return {
						id: "#" + el.id,
						tag: tag,
						metrics: metricLines.join('\n')
					};
				});
			})()`, selector, propJs, colorFormat)
			return chromedp.Evaluate(script, &items).Do(ctx)
		}),
	)

	if err != nil {
		return nil, fmt.Errorf("navigation/list failed: %w", err)
	}

	activeAuditMux.Lock()
	elementTotal += len(items)
	activeAuditMux.Unlock()

	// STEP 2: Screenshot each element INDEPENDENTLY
	for i, item := range items {
		select {
		case <-tCtx.Done():
			return results, tCtx.Err()
		default:
		}

		var buf []byte
		eCtx, eCancel := context.WithTimeout(tCtx, 15*time.Second)
		err := chromedp.Run(eCtx,
			chromedp.ScrollIntoView(item["id"]),
			// chromedp.Sleep(500*time.Millisecond),
			chromedp.Screenshot(item["id"], &buf, chromedp.ByQuery),
		)
		eCancel()

		if err == nil {
			results = append(results, LayoutElement{URL: url, Tag: item["tag"], Metrics: item["metrics"], Image: buf})
		} else {
			log.Printf("[AUDIT] Skip element %d (%s) on %s: %v", i, item["id"], url, err)
		}
	}

	return results, nil
}

// --- PDF GEN ---

func generateSitePDF(filename string, results []LayoutElement) {
	log.Printf("[PDF] Starting generation of %s with %d elements...", filename, len(results))
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(15, 15, 15)
	pdf.SetAutoPageBreak(true, 20)

	// Group elements by URL
	groups := make(map[string][]LayoutElement)
	var urls []string
	for _, res := range results {
		if _, exists := groups[res.URL]; !exists {
			urls = append(urls, res.URL)
		}
		groups[res.URL] = append(groups[res.URL], res)
	}

	// SECTION 1: Contents Overview / Table of Contents
	pdf.AddPage()
	pdf.SetFont("Arial", "B", 24)
	pdf.SetTextColor(37, 99, 235)
	pdf.Cell(0, 20, "Audit Report Overview")
	pdf.Ln(20)
	pdf.SetFont("Arial", "", 12)
	pdf.SetTextColor(100, 116, 139)
	pdf.Cell(0, 10, fmt.Sprintf("Total Pages Audited: %d", len(urls)))
	pdf.Ln(8)
	pdf.Cell(0, 10, fmt.Sprintf("Total Elements Captured: %d", len(results)))
	pdf.Ln(15)

	// SECTION 2: Captures grouped by URL
	for _, u := range urls {
		pdf.AddPage()

		// Page Section Header
		pdf.SetFont("Arial", "B", 18)
		pdf.SetTextColor(15, 23, 42)
		pdf.Cell(0, 10, "Page: "+u)
		pdf.Ln(12)
		pdf.SetDrawColor(203, 213, 225)
		pdf.Line(pdf.GetX(), pdf.GetY(), 195, pdf.GetY())
		pdf.Ln(8)

		for i, res := range groups[u] {
			// Determine approximate height needed (header + metrics + image cap)
			// Small items: 60mm, Large items: up to 120mm
			if pdf.GetY() > 210 {
				pdf.AddPage()
			}

			// Element Label
			pdf.SetFont("Arial", "B", 12)
			pdf.SetTextColor(37, 99, 235)
			pdf.Cell(0, 8, fmt.Sprintf("%d. Element: <%s>", i+1, strings.ToUpper(res.Tag)))
			pdf.Ln(8)

			// Metrics Box
			pdf.SetFillColor(248, 250, 252)
			pdf.SetFont("Courier", "", 9)
			pdf.SetTextColor(71, 85, 105)
			pdf.MultiCell(0, 4, res.Metrics, "1", "L", true)
			pdf.Ln(4)

			// Screenshot
			if len(res.Image) > 0 {
				imgName := fmt.Sprintf("img_%d_%d", time.Now().UnixNano(), i)
				// Use bytes.NewReader to prevent binary corruption
				tp := pdf.RegisterImageOptionsReader(imgName, gofpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(res.Image))
				if tp != nil {
					w, h := tp.Extent()
					displayW := 150.0
					displayH := (displayW / w) * h

					// Cap image height to allow more items per page
					if displayH > 80 {
						displayH = 80
						displayW = (displayH / h) * w
					}

					// Check page break again before rendering image
					if pdf.GetY()+displayH > 275 {
						pdf.AddPage()
					}

					pdf.ImageOptions(imgName, 20, pdf.GetY(), displayW, displayH, false, gofpdf.ImageOptions{ImageType: "PNG"}, 0, "")
					pdf.Ln(displayH + 10)
				}
			} else {
				pdf.Ln(5)
			}

			// Visual Separator between elements
			pdf.SetDrawColor(241, 245, 249)
			pdf.Line(20, pdf.GetY(), 190, pdf.GetY())
			pdf.Ln(10)
		}
	}

	err := pdf.OutputFileAndClose(filename)
	if err != nil {
		log.Printf("[ERR] PDF Output: %v", err)
	} else {
		log.Printf("[PDF] Successfully saved %s", filename)
	}
}

func main() {
	http.HandleFunc("/", handleHome)
	http.HandleFunc("/events", eventsHandler)
	http.HandleFunc("/discover", discoverPages)
	http.HandleFunc("/analyze", analyze)
	http.HandleFunc("/stop", stopAudit)
	http.HandleFunc("/download", handleDownload)

	log.Println("AuditView Server starting on http://localhost:8090")
	if err := http.ListenAndServe(":8090", nil); err != nil {
		log.Fatalf("[FATAL] Server failed: %v", err)
	}
}
